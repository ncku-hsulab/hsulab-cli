//go:build darwin || linux

package localapi

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The local API wraps each accepted connection (peerConn). A half-close through that wrapper must reach
// the client as EOF: `hsulab connect ssh proxy` exits on EOF, and ssh exits with it (a revoked session is cut
// within the 2 s budget only if the EOF arrives).
func TestPeerConnHalfCloseReachesTheClient(t *testing.T) {
	// Unix socket paths are short; keep them in a short temporary directory (see startServer).
	dir, err := os.MkdirTemp("", "hsd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	wrapped := &peerConn{Conn: srv}
	if err := wrapped.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAll(client); err != nil {
		t.Fatalf("the client did not see EOF: %v", err)
	}
}
