//go:build linux

package forward

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
)

// peerUID returns the account that owns the client socket of the local connection c, from the kernel's socket tables.
// An error means the account could not be found; the caller then refuses the connection.
func peerUID(c net.Conn) (int, bool, error) {
	client, server, ok := connEnds(c)
	if !ok {
		return 0, false, errors.New("not a TCP connection")
	}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		table, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if uid, found := socketTableUID(table, client, server, binary.NativeEndian); found {
			return uid, true, nil
		}
	}
	return 0, false, errors.New("socket not in /proc/net/tcp")
}

// connEnds returns the client endpoint (the peer's own address) and the server endpoint of an accepted TCP connection.
func connEnds(c net.Conn) (client, server netip.AddrPort, ok bool) {
	r, rok := c.RemoteAddr().(*net.TCPAddr)
	l, lok := c.LocalAddr().(*net.TCPAddr)
	if !rok || !lok {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	unmap := func(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }
	return unmap(r.AddrPort()), unmap(l.AddrPort()), true
}
