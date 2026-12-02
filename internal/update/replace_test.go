package update

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSwapRunningMovesTheOldBinaryAside(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "hsulab.exe")
	next := filepath.Join(dir, ".hsulab-update-1")
	for path, content := range map[string]string{target: "old", next: "new"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// An aside binary that cannot be removed (still running, on Windows) must not block the update.
	if err := os.MkdirAll(filepath.Join(target+".old", "busy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := swapRunning(target, next); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new" {
		t.Fatalf("target holds %q", got)
	}
	matches, _ := filepath.Glob(target + ".old-*")
	if len(matches) != 1 {
		t.Fatalf("want one uniquely named aside binary, got %v", matches)
	}
	if got, _ := os.ReadFile(matches[0]); string(got) != "old" {
		t.Fatalf("aside binary holds %q", got)
	}
	removeOld(target)
	if matches, _ := filepath.Glob(target + ".old-*"); len(matches) != 0 {
		t.Fatalf("aside binaries left: %v", matches)
	}
}

func TestReplaceExecutableReportsReadOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory modes do not restrict this user")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "hsulab")
	if err := os.WriteFile(target, []byte("old"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err := replaceExecutable(target, []byte("new"))
	var nw *NotWritableError
	if !errors.As(err, &nw) || nw.Dir != dir {
		t.Fatalf("err = %v, want NotWritableError for %s", err, dir)
	}
	if !strings.Contains(err.Error(), dir) {
		t.Fatalf("message %q does not name the directory", err)
	}
}
