package service

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The binary's directory must let any account traverse it: sshd runs the principals helper as nobody, and the
// helper execs the binary. A 0750 directory made every Portal-certificate login fail (found in e2e-local).
func TestCopyBinaryDirectoryIsTraversable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "libexec", "hsulabd", "hsulab")
	if err := copyBinary(src, dst); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Dir(dst))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o005 != 0o005 {
		t.Fatalf("directory %s is %v: other accounts cannot traverse it", filepath.Dir(dst), fi.Mode().Perm())
	}
}
