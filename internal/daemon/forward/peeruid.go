package forward

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Mounts listen on loopback, where every local account can connect. A mount carries its owner's access, so hsulabd
// serves a local connection only when it comes from the owner's account or root (H3). Linux names the account of each
// TCP socket in /proc/net/tcp{,6}; peerUID reads it there (peeruid_linux.go). macOS and Windows have no such table
// without privileged APIs, so there the mounts stay open to every local account: a documented residual on shared
// computers, which run Linux.

// localPeerAllowed reports whether the account behind the local connection c may use a mount. allow decides for a known
// account; where the account cannot be known (not Linux) the connection is allowed.
func localPeerAllowed(c net.Conn, allow func(uid int) bool) bool {
	if allow == nil {
		return true
	}
	uid, known, err := peerUID(c)
	if err != nil {
		return false
	}
	return !known || allow(uid)
}

// socketTableUID finds the socket whose local end is client and whose remote end is server in a /proc/net/tcp or tcp6
// table, and returns the uid column of that line. order is the kernel's byte order, in which each 32-bit word of an
// address is printed.
func socketTableUID(table []byte, client, server netip.AddrPort, order binary.ByteOrder) (int, bool) {
	sc := bufio.NewScanner(bytes.NewReader(table))
	first := true
	for sc.Scan() {
		if first { // header line
			first = false
			continue
		}
		// fields: sl, local_address, rem_address, st, tx_queue:rx_queue, tr:tm->when, retrnsmt, uid, ...
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		local, lok := parseTableEndpoint(fields[1], order)
		remote, rok := parseTableEndpoint(fields[2], order)
		if !lok || !rok || local != client || remote != server {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		return uid, err == nil
	}
	return 0, false
}

// parseTableEndpoint decodes "0100007F:1F90": the address as 32-bit words in the kernel's byte order, then the port.
func parseTableEndpoint(s string, order binary.ByteOrder) (netip.AddrPort, bool) {
	addrHex, portHex, ok := strings.Cut(s, ":")
	if !ok || (len(addrHex) != 8 && len(addrHex) != 32) {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:], order.Uint32(raw[i:]))
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}
