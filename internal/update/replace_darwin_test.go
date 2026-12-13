package update

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestManagedMacReplacement(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "managed")
	if err := os.WriteFile(target, []byte("before"), 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	links := []string{filepath.Join(root, "system"), filepath.Join(root, "user")}
	for _, link := range links {
		if err = os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if err = replaceExecutable(target, []byte("after")); err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		got, err := os.ReadFile(link)
		if err != nil || string(got) != "after" {
			t.Fatalf("stale command: %q %v", got, err)
		}
	}
	got, err := io.ReadAll(old)
	if err != nil || string(got) != "before" {
		t.Fatal("running binary modified in place")
	}
}
