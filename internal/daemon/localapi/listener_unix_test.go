//go:build !windows

package localapi

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// testListener listens on a short unix socket path (macOS limits its length).
func testListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "hsd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	return ln, sock
}
