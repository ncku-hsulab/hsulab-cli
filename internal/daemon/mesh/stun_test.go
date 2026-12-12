//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func stunLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{}
	s, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*net.UDPConn)
}

func stunReply(tx []byte) []byte {
	// A padded SOFTWARE attribute and the RFC 5769 IPv4 XOR address
	// 192.0.2.1:32853. The transaction must come from the actual request.
	raw := []byte{
		0x01, 0x01, 0x00, 0x14, 0x21, 0x12, 0xa4, 0x42,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x80, 0x22, 0, 3, 'l', 'a', 'b', 0,
		0, 0x20, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
	}
	copy(raw[8:20], tx)
	return raw
}

func TestMeshSTUNBinding(t *testing.T) {
	socket, server, other := stunLoopback(t), stunLoopback(t), stunLoopback(t)
	endpoint := server.LocalAddr().String()
	var previous []byte
	for _, mode := range []string{"success", "other source", "wrong transaction", "cancel", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			wait := time.Second
			if mode == "timeout" {
				wait = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), wait)
			defer cancel()
			result := make(chan netip.AddrPort, 1)
			go func() { result <- discoverMapped(ctx, socket, endpoint) }()
			if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var buf [64]byte
			n, from, err := server.ReadFromUDPAddrPort(buf[:])
			if err != nil || n != 20 || from.String() != socket.LocalAddr().String() || !bytes.Equal(buf[:8], []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}) {
				t.Fatalf("invalid binding request: %d bytes from %v: %v", n, from, err)
			}
			tx := buf[8:20]
			if bytes.Equal(tx, previous) || bytes.Equal(tx, make([]byte, 12)) {
				t.Fatal("missing fresh transaction")
			}
			previous = bytes.Clone(tx)
			raw := stunReply(tx)
			reply := server
			switch mode {
			case "other source":
				reply = other
			case "wrong transaction":
				raw[8] ^= 1
			case "cancel":
				cancel()
			}
			if mode != "cancel" && mode != "timeout" {
				if _, err = reply.WriteToUDPAddrPort(raw, from); err != nil {
					t.Fatal(err)
				}
			}
			var want netip.AddrPort
			if mode == "success" {
				want = netip.MustParseAddrPort("192.0.2.1:32853")
			}
			if got := <-result; got != want {
				t.Fatalf("got %v want %v", got, want)
			}
			// An expired STUN deadline must not break subsequent direct probes.
			if _, err = server.WriteToUDPAddrPort([]byte{1}, from); err != nil {
				t.Fatal(err)
			}
			guard := time.AfterFunc(2*time.Second, func() { _ = socket.Close() })
			defer guard.Stop()
			if n, _, err = socket.ReadFromUDPAddrPort(buf[:]); err != nil || n != 1 {
				t.Fatalf("socket was not restored: %v", err)
			}
		})
	}
}

func TestMeshSTUNInvalidResponse(t *testing.T) {
	var tx [12]byte
	for name, corrupt := range map[string]func([]byte) []byte{
		"short":       func(p []byte) []byte { return p[:19] },
		"type":        func(p []byte) []byte { p[0] = 0; return p },
		"cookie":      func(p []byte) []byte { p[4] ^= 1; return p },
		"length":      func(p []byte) []byte { p[3]--; return p },
		"truncated":   func(p []byte) []byte { p[31] = 12; return p },
		"family":      func(p []byte) []byte { p[33] = 2; return p },
		"zero port":   func(p []byte) []byte { copy(p[34:], p[4:6]); return p },
		"unspecified": func(p []byte) []byte { copy(p[36:], p[4:8]); return p },
		"no xor":      func(p []byte) []byte { p[29] = 1; return p },
		"duplicate":   func(p []byte) []byte { p[3] += 12; return append(p, p[28:]...) },
		"bad tail":    func(p []byte) []byte { binary.BigEndian.PutUint16(p[2:], 24); return append(p, 0x80, 1, 0, 4) },
	} {
		if stunMapped(corrupt(stunReply(tx[:])), tx).IsValid() {
			t.Fatalf("accepted %s", name)
		}
	}
}
