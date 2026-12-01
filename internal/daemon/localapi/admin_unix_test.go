//go:build darwin || linux

package localapi

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func isRoot() bool { return os.Getuid() == 0 }

func currentUID() int { return os.Getuid() }

// startResetServer serves a backend that can reset-lock on a Unix socket that admits the allowlist's UIDs.
func startResetServer(t *testing.T, allow Allowlist) (string, context.CancelFunc) {
	t.Helper()
	dir, err := os.MkdirTemp("", "hsd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := ListenUnix(path, allow)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = Serve(ctx, ln, &resetBackend{fakeBackend: &fakeBackend{}}) }()
	return path, cancel
}
