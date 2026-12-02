//go:build windows

package update

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The update replaces a binary that is running, as `hsulab update` and hsulabd do.
func TestReplaceExecutableWhileRunning(t *testing.T) {
	src := filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skipf("no ping.exe to run: %v", err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "hsulab.exe")
	if err := os.WriteFile(target, data, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, target, "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()

	if err := os.WriteFile(target, []byte("x"), 0o700); err == nil {
		t.Fatal("expected a running image to refuse a plain overwrite")
	}
	if err := replaceExecutable(target, []byte("new")); err != nil {
		t.Fatalf("replace a running binary: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new" {
		t.Fatalf("target holds %q", got)
	}
	// A second update while the first old binary still runs.
	if err := replaceExecutable(target, []byte("newer")); err != nil {
		t.Fatalf("second update while the old image runs: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "newer" {
		t.Fatalf("target holds %q", got)
	}
}
