//go:build darwin || linux

package localapi

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// A Unix connection is the owner when its uid is the allowlist's owner uid. Root is never the owner.
func TestUnixPeerOwnerIsTheAllowlistOwner(t *testing.T) {
	dir, err := os.MkdirTemp("", "hsl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	uid := os.Getuid()
	for _, tc := range []struct {
		name  string
		owner int
		want  bool
	}{
		{"owner account", uid, uid != 0},
		{"another account is allowed but not the owner", uid + 1, false},
	} {
		path := filepath.Join(dir, "s.sock")
		ln, err := ListenUnix(path, Allowlist{UIDs: []int{uid}, OwnerUID: tc.owner})
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			accepted <- c
		}()
		client, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		c := <-accepted
		if c == nil {
			t.Fatalf("%s: connection not accepted", tc.name)
		}
		pc, ok := c.(*peerConn)
		if !ok {
			t.Fatalf("%s: accepted connection has no peer identity", tc.name)
		}
		if got := pc.peerInfo().Owner; got != tc.want {
			t.Errorf("%s: Owner = %v, want %v", tc.name, got, tc.want)
		}
		_ = client.Close()
		_ = c.Close()
		_ = ln.Close()
		_ = os.Remove(path)
	}
}
