//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const (
	stunCookie = 0x2112a442
	stunHeader = 20
)

// discoverMapped performs a single RFC 8489 Binding transaction before the
// direct-path reader takes ownership of this unconnected IPv4 socket. The
// result is only a candidate. It cannot authenticate a peer or promote a path.
func discoverMapped(ctx context.Context, socket *net.UDPConn, server string) netip.AddrPort {
	var none netip.AddrPort
	if socket == nil {
		return none
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	defer func() { _ = socket.SetDeadline(time.Time{}) }()
	host, service, err := net.SplitHostPort(server)
	if err != nil || host == "" || ctx.Err() != nil {
		return none
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil || port == 0 {
		return none
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 || ctx.Err() != nil {
		return none
	}
	ip := ips[0].Unmap()
	if !ip.Is4() || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
		return none
	}
	dst := netip.AddrPortFrom(ip, uint16(port))
	deadline, _ := ctx.Deadline()
	if socket.SetDeadline(deadline) != nil {
		return none
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = socket.SetDeadline(time.Now())
		close(interrupted)
	})
	// Do not let a racing cancellation install a deadline after handoff.
	defer func() {
		if !stop() {
			<-interrupted
		}
	}()
	var request [stunHeader]byte
	binary.BigEndian.PutUint16(request[:2], 0x0001)
	binary.BigEndian.PutUint32(request[4:8], stunCookie)
	rand.Read(request[8:])
	if n, e := socket.WriteToUDPAddrPort(request[:], dst); e != nil || n != len(request) {
		return none
	}
	// One extra byte distinguishes an oversized datagram from a legal frame.
	var buf [2049]byte
	n, from, err := socket.ReadFromUDPAddrPort(buf[:])
	if err != nil || ctx.Err() != nil || n == len(buf) || from != dst {
		return none
	}
	return stunMapped(buf[:n], [12]byte(request[8:]))
}

func stunMapped(raw []byte, transaction [12]byte) netip.AddrPort {
	var none, mapped netip.AddrPort
	if len(raw) < stunHeader || len(raw)%4 != 0 || binary.BigEndian.Uint16(raw) != 0x0101 ||
		int(binary.BigEndian.Uint16(raw[2:])) != len(raw)-stunHeader ||
		binary.BigEndian.Uint32(raw[4:]) != stunCookie || !bytes.Equal(raw[8:stunHeader], transaction[:]) {
		return none
	}
	// Validate every TLV including padding and attributes after the address.
	for data := raw[stunHeader:]; len(data) > 0; {
		kind := binary.BigEndian.Uint16(data)
		size := int(binary.BigEndian.Uint16(data[2:]))
		padded := (size + 3) &^ 3
		data = data[4:]
		if padded > len(data) {
			return none
		}
		if kind == 0x0020 { // XOR-MAPPED-ADDRESS
			if mapped.IsValid() || size != 8 || data[1] != 1 {
				return none
			}
			port := binary.BigEndian.Uint16(data[2:]) ^ (stunCookie >> 16)
			var octets [4]byte
			binary.BigEndian.PutUint32(octets[:], binary.BigEndian.Uint32(data[4:])^stunCookie)
			ip := netip.AddrFrom4(octets)
			if port == 0 || !ip.IsGlobalUnicast() {
				return none
			}
			mapped = netip.AddrPortFrom(ip, port)
		}
		data = data[padded:]
	}
	return mapped
}
