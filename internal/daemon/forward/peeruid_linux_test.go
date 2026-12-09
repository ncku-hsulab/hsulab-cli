//go:build linux

package forward

import (
	"context"
	"net"
	"os"
	"testing"
)

// On Linux the account behind a loopback connection is the one that opened it.
func TestPeerUIDOfLoopbackConnection(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	uid, known, err := peerUID(server)
	if err != nil || !known || uid != os.Getuid() {
		t.Fatalf("peerUID = %d %v %v, want %d", uid, known, err, os.Getuid())
	}
	if localPeerAllowed(server, func(int) bool { return false }) {
		t.Fatal("a refused account was allowed")
	}
}
